// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package sources

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/holder"
	"github.com/Privasys/container-app-attribute-verifier/internal/ivkey"
	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// TestIV is an identity verifier for tests: its key and the receipts it
// signs, in the identity verifier's own format.
type TestIV struct {
	Priv *ecdsa.PrivateKey
	Kid  string
}

func NewTestIV(t *testing.T) *TestIV {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &TestIV{Priv: k, Kid: "iv-kid-1"}
}

// Key implements IVRKeys.
func (iv *TestIV) Key(ctx context.Context, kid string) (*ivkey.Key, error) {
	if kid != iv.Kid {
		return nil, ivkey.ErrUnknownKid
	}
	return &ivkey.Key{Kid: kid, Pub: &iv.Priv.PublicKey, AppIDHex: "0123456789abcdef0123456789abcdef"}, nil
}

func commitTo(value string, salt []byte) string {
	h := sha256.New()
	h.Write([]byte(value))
	h.Write(salt)
	return jose.B64(h.Sum(nil))
}

// ivrCase is a receipt and the material a wallet sends with it.
type ivrCase struct {
	claims map[string]any
	fields map[string]IVRField
	header map[string]any
}

var testValues = map[string]string{
	"given_name": "Alice", "family_name": "Example", "birthdate": "1990-05-17",
	"nationality": "GBR", "document_number": "123456789", "document_type": "P",
	"issuing_state": "GBR", "sex": "F", "doc_expiry": "2031-08-01",
	"place_of_birth": "London", "personal_number": "AB123456C",
	"picture_id": jose.B64([]byte("portrait-bytes")), "picture_dg2": jose.B64([]byte("portrait-bytes")),
}

func newCase(device *ecdsa.PublicKey, now time.Time) *ivrCase {
	c := &ivrCase{fields: map[string]IVRField{}, header: map[string]any{"alg": "ES256", "typ": IVRTyp, "kid": "iv-kid-1"}}
	commitments := map[string]any{}
	for f, v := range testValues {
		salt := make([]byte, 16)
		_, _ = rand.Read(salt)
		commitments[f] = commitTo(v, salt)
		if f != "picture_dg2" && f != "picture_id" {
			c.fields[f] = IVRField{Value: v, Salt: jose.B64(salt)}
		}
	}
	c.claims = map[string]any{
		"v": 1, "jti": "ivr-jti-1", "measurement": "sha256:iv", "verifier_id": "privasys-identity",
		"holder_binding": holder.DeviceBinding(jose.SEC1(device)),
		"doc": map[string]any{"passive_auth": true, "chip_auth": true, "doc_type": "P", "issuing_state": "GBR",
			"doc_expiry": "2031-08-01", "not_expired": true, "dsc_time_valid": true, "mrz_valid": true},
		"biometric":   map[string]any{"face_match": true, "liveness_score": 0.98},
		"commitments": commitments,
		"iat":         now.Add(-time.Hour).Unix(),
		"exp":         now.Add(180 * 24 * time.Hour).Unix(),
	}
	return c
}

// openPortrait commits to a portrait under a fresh salt and opens it.
func (c *ivrCase) openPortrait(name string) {
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)
	c.claims["commitments"].(map[string]any)[name] = commitTo(testValues[name], salt)
	c.fields[name] = IVRField{Value: testValues[name], Salt: jose.B64(salt)}
}

func (c *ivrCase) sign(t *testing.T, iv *TestIV) string {
	hb, _ := json.Marshal(c.header)
	pb, _ := json.Marshal(c.claims)
	in := jose.B64(hb) + "." + jose.B64(pb)
	sig, err := jose.SignES256Raw(iv.Priv, []byte(in))
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + jose.B64(sig)
}

type ivrEnv struct {
	iv         *TestIV
	device     *ecdsa.PrivateKey
	commitment string
	now        time.Time
}

func newEnv(t *testing.T) *ivrEnv {
	d, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return &ivrEnv{iv: NewTestIV(t), device: d, commitment: "holder-commitment-1", now: time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)}
}

func (e *ivrEnv) check(t *testing.T, c *ivrCase, picture bool) (*Result, error) {
	m := IVRMaterial{IVR: c.sign(t, e.iv), Fields: c.fields, IncludePicture: picture}
	return CheckIVR(context.Background(), e.iv, m, jose.SEC1(&e.device.PublicKey), e.commitment, e.now)
}

func attrs(r *Result) map[string]any {
	out := map[string]any{}
	for _, v := range r.Values {
		out[v.Attr] = v.Value
	}
	return out
}

func TestIVRHappyPath(t *testing.T) {
	e := newEnv(t)
	c := newCase(&e.device.PublicKey, e.now)
	c.claims["holder_commitment"] = e.commitment
	c.openPortrait("picture_id")
	r, err := e.check(t, c, true)
	if err != nil {
		t.Fatal(err)
	}
	a := attrs(r)
	want := map[string]any{
		"given_name_id": "Alice", "family_name_id": "Example", "birthdate_id": "1990-05-17", "nationality_id": "GBR",
		"document_number": "123456789", "document_type": "P", "issuing_state": "GBR", "sex": "F",
		"doc_expiry": "2031-08-01", "place_of_birth": "London", "personal_number": "AB123456C",
		"picture_id": testValues["picture_id"], "age_over_18": true, "age_over_21": true,
	}
	if len(a) != len(want) {
		t.Fatalf("attributes %v", a)
	}
	for k, v := range want {
		if a[k] != v {
			t.Fatalf("%s = %v, want %v", k, a[k], v)
		}
	}
	if r.Source != IVRSource || r.Method != "proven" {
		t.Fatalf("source %q method %q", r.Source, r.Method)
	}
	if !r.DocExpiry.Equal(time.Date(2031, 8, 1, 0, 0, 0, 0, time.UTC)) || !r.NotAfter.Equal(time.Unix(c.claims["exp"].(int64), 0)) {
		t.Fatalf("doc expiry %v, not after %v", r.DocExpiry, r.NotAfter)
	}
	if EvidenceIVRJTI(r.Evidence) != "ivr-jti-1" || !EvidenceDocExpiry(r.Evidence).Equal(r.DocExpiry) {
		t.Fatalf("evidence %v", r.Evidence)
	}
	// A receipt without a holder commitment is bound by the device alone;
	// a subset of fields proves only those.
	c = newCase(&e.device.PublicKey, e.now)
	c.fields = map[string]IVRField{"nationality": c.fields["nationality"]}
	r, err = e.check(t, c, false)
	if err != nil || len(r.Values) != 1 || attrs(r)["nationality_id"] != "GBR" {
		t.Fatalf("%v %v", r, err)
	}
}

func TestIVRRefusals(t *testing.T) {
	type spoil func(t *testing.T, e *ivrEnv, c *ivrCase) bool // returns include_picture
	cases := map[string]spoil{
		"bad signature": func(t *testing.T, e *ivrEnv, c *ivrCase) bool { return false }, // signed below by another key
		"wrong typ":     func(t *testing.T, e *ivrEnv, c *ivrCase) bool { c.header["typ"] = "JWT"; return false },
		"unknown kid": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.header["kid"] = "other"
			return false
		},
		"expired": func(t *testing.T, e *ivrEnv, c *ivrCase) bool { c.claims["exp"] = e.now.Unix(); return false },
		"passive_auth false": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.claims["doc"].(map[string]any)["passive_auth"] = false
			return false
		},
		"passive_auth absent": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			delete(c.claims["doc"].(map[string]any), "passive_auth")
			return false
		},
		"face_match false": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.claims["biometric"].(map[string]any)["face_match"] = false
			return false
		},
		"binding mismatch": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			c.claims["holder_binding"] = holder.DeviceBinding(jose.SEC1(&other.PublicKey))
			return false
		},
		"commitment missing in request": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.claims["holder_commitment"] = e.commitment
			e.commitment = ""
			return false
		},
		"another holder's commitment": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.claims["holder_commitment"] = "someone-else"
			return false
		},
		"unknown field": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.fields["email"] = c.fields["sex"]
			return false
		},
		"field not in commitments": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			delete(c.claims["commitments"].(map[string]any), "place_of_birth")
			return false
		},
		"short salt": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			f := c.fields["sex"]
			s, _ := jose.UnB64(f.Salt)
			f.Salt = jose.B64(s[:15])
			c.fields["sex"] = f
			return false
		},
		"bad commitment": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			f := c.fields["birthdate"]
			f.Value = "1980-05-17"
			c.fields["birthdate"] = f
			return false
		},
		"picture_dg2": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.openPortrait("picture_dg2")
			return true
		},
		"picture without include flag": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.openPortrait("picture_id")
			return false
		},
		"picture over 100 KiB": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			big := strings.Repeat("A", IVRMaxPicture+1)
			salt := make([]byte, 16)
			c.claims["commitments"].(map[string]any)["picture_id"] = commitTo(big, salt)
			c.fields["picture_id"] = IVRField{Value: big, Salt: jose.B64(salt)}
			return true
		},
		"no field": func(t *testing.T, e *ivrEnv, c *ivrCase) bool { c.fields = nil; return false },
		"no document expiry": func(t *testing.T, e *ivrEnv, c *ivrCase) bool {
			c.claims["doc"].(map[string]any)["doc_expiry"] = ""
			return false
		},
		"not version 1": func(t *testing.T, e *ivrEnv, c *ivrCase) bool { c.claims["v"] = 2; return false },
	}
	for name, s := range cases {
		e := newEnv(t)
		c := newCase(&e.device.PublicKey, e.now)
		pic := s(t, e, c)
		signer := e.iv
		if name == "bad signature" {
			signer = &TestIV{Priv: mustKey(), Kid: e.iv.Kid}
		}
		m := IVRMaterial{IVR: c.sign(t, signer), Fields: c.fields, IncludePicture: pic}
		r, err := CheckIVR(context.Background(), e.iv, m, jose.SEC1(&e.device.PublicKey), e.commitment, e.now)
		if err == nil {
			t.Fatalf("%s: accepted %v", name, attrs(r))
		}
		t.Logf("%s: %v", name, err)
		// No refusal carries a field value or a salt.
		for _, f := range c.fields {
			if len(f.Value) > 3 && strings.Contains(err.Error(), f.Value) || strings.Contains(err.Error(), f.Salt) {
				t.Fatalf("%s: the error carries a value or salt: %v", name, err)
			}
		}
	}
	// A picture exactly at the limit passes.
	e := newEnv(t)
	c := newCase(&e.device.PublicKey, e.now)
	edge := strings.Repeat("A", IVRMaxPicture)
	salt := make([]byte, 16)
	c.claims["commitments"].(map[string]any)["picture_id"] = commitTo(edge, salt)
	c.fields = map[string]IVRField{"picture_id": {Value: edge, Salt: jose.B64(salt)}}
	if _, err := e.check(t, c, true); err != nil {
		t.Fatalf("picture at the limit: %v", err)
	}
}

func mustKey() *ecdsa.PrivateKey {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	return k
}

// The material is read strictly: a field sent twice, or a member the
// material does not have, is refused.
func TestIVRMaterialStrict(t *testing.T) {
	ok := `{"ivr":"a.b.c","fields":{"sex":{"value":"F","salt":"AAAAAAAAAAAAAAAAAAAAAA"}},"include_picture":false}`
	if m, err := ParseIVRMaterial([]byte(ok)); err != nil || m.Fields["sex"].Value != "F" {
		t.Fatalf("%v %v", m, err)
	}
	for _, bad := range []string{
		`{"ivr":"a.b.c","fields":{"sex":{"value":"F","salt":"x"},"sex":{"value":"M","salt":"y"}}}`,
		`{"ivr":"a.b.c","ivr":"d.e.f","fields":{}}`,
		`{"ivr":"a.b.c","fields":{},"extra":1}`,
		`{"ivr":"a.b.c","fields":{"sex":{"value":"F","salt":"x","note":"y"}}}`,
		`{"ivr":"a.b.c","fields":[]}`,
	} {
		if _, err := ParseIVRMaterial([]byte(bad)); err == nil {
			t.Fatalf("accepted %s", bad)
		}
	}
}

func TestAgeOver(t *testing.T) {
	d := func(s string) time.Time {
		t, err := time.Parse(time.DateOnly, s)
		if err != nil {
			panic(err)
		}
		return t
	}
	for _, c := range []struct {
		born, now string
		n         int
		want      bool
	}{
		{"2008-12-16", "2026-12-16", 18, true},  // the 18th birthday itself
		{"2008-12-17", "2026-12-16", 18, false}, // the day before it
		{"2008-12-15", "2026-12-16", 18, true},
		{"2005-12-16", "2026-12-16", 21, true},
		{"2005-12-17", "2026-12-16", 21, false},
		{"2008-02-29", "2026-02-28", 18, false}, // a leap-day birth comes of age on 1 March
		{"2008-02-29", "2026-03-01", 18, true},
		{"2008-02-29", "2028-02-29", 20, true},
	} {
		if got := AgeAtLeast(d(c.born), d(c.now).Add(23*time.Hour), c.n); got != c.want {
			t.Fatalf("born %s, on %s, %d: got %v", c.born, c.now, c.n, got)
		}
	}
}

// age_over_N is issued only when true, from the proven birth date.
func TestIVRAgeClaimsOnlyWhenTrue(t *testing.T) {
	e := newEnv(t)
	for _, c := range []struct {
		born       string
		o18, o21   bool
		attrsCount int
	}{
		{"1990-05-17", true, true, 3},
		{"2006-01-01", true, false, 2}, // 20 on 2026-12-16
		{"2010-01-01", false, false, 1},
		{"2008-12-16", true, false, 2}, // 18 today
		{"2008-12-17", false, false, 1},
	} {
		cs := newCase(&e.device.PublicKey, e.now)
		salt := make([]byte, 16)
		cs.claims["commitments"].(map[string]any)["birthdate"] = commitTo(c.born, salt)
		cs.fields = map[string]IVRField{"birthdate": {Value: c.born, Salt: jose.B64(salt)}}
		r, err := e.check(t, cs, false)
		if err != nil {
			t.Fatal(err)
		}
		a := attrs(r)
		_, has18 := a["age_over_18"]
		_, has21 := a["age_over_21"]
		if has18 != c.o18 || has21 != c.o21 || len(a) != c.attrsCount || a["birthdate_id"] != c.born {
			t.Fatalf("born %s: %v", c.born, a)
		}
		for k, v := range a {
			if strings.HasPrefix(k, "age_over_") && v != true {
				t.Fatalf("%s = %v", k, v)
			}
		}
	}
}

func TestIVRNoKeys(t *testing.T) {
	_, err := CheckIVR(context.Background(), nil, IVRMaterial{}, nil, "", time.Now())
	if err == nil {
		t.Fatal("accepted without a key source")
	}
	var src ivkey.Source
	_, err = CheckIVR(context.Background(), &src, IVRMaterial{IVR: newCase(&mustKey().PublicKey, time.Now()).sign(t, NewTestIV(t))}, nil, "", time.Now())
	if !errors.Is(err, ivkey.ErrNoVerifiers) {
		t.Fatalf("empty pin list: %v", err)
	}
}

// countingKeys counts key lookups, which may dial.
type countingKeys struct {
	IVRKeys
	n int
}

func (c *countingKeys) Key(ctx context.Context, kid string) (*ivkey.Key, error) {
	c.n++
	return c.IVRKeys.Key(ctx, kid)
}

// A receipt whose stated exp has passed, or whose typ or alg is wrong, is
// refused before the key is looked up, even unsigned.
func TestIVRPreChecksBeforeKeyLookup(t *testing.T) {
	e := newEnv(t)
	for name, spoil := range map[string]func(c *ivrCase){
		"expired":       func(c *ivrCase) { c.claims["exp"] = e.now.Add(-time.Second).Unix() },
		"exp now":       func(c *ivrCase) { c.claims["exp"] = e.now.Unix() },
		"no exp":        func(c *ivrCase) { delete(c.claims, "exp") },
		"wrong typ":     func(c *ivrCase) { c.header["typ"] = "JWT" },
		"wrong alg":     func(c *ivrCase) { c.header["alg"] = "ES384" },
		"alg none":      func(c *ivrCase) { c.header["alg"] = "none" },
		"no typ":        func(c *ivrCase) { delete(c.header, "typ") },
		"exp as string": func(c *ivrCase) { c.claims["exp"] = "never" },
	} {
		c := newCase(&e.device.PublicKey, e.now)
		spoil(c)
		tok := c.sign(t, e.iv)
		// Not signed at all: the pre-checks must not need the signature.
		unsigned := tok[:strings.LastIndex(tok, ".")+1] + "AAAA"
		keys := &countingKeys{IVRKeys: e.iv}
		for _, ivr := range []string{tok, unsigned} {
			_, err := CheckIVR(context.Background(), keys, IVRMaterial{IVR: ivr, Fields: c.fields},
				jose.SEC1(&e.device.PublicKey), e.commitment, e.now)
			if err == nil {
				t.Fatalf("%s: accepted", name)
			}
		}
		if keys.n != 0 {
			t.Fatalf("%s: %d key lookups before refusing", name, keys.n)
		}
	}
	// A good receipt does look its key up, once.
	keys := &countingKeys{IVRKeys: e.iv}
	c := newCase(&e.device.PublicKey, e.now)
	if _, err := CheckIVR(context.Background(), keys, IVRMaterial{IVR: c.sign(t, e.iv), Fields: c.fields},
		jose.SEC1(&e.device.PublicKey), e.commitment, e.now); err != nil || keys.n != 1 {
		t.Fatalf("%v, %d lookups", err, keys.n)
	}
}

// A receipt for a document whose expiry date has passed is refused, even
// with the receipt itself still valid; the expiry day itself still counts.
func TestIVRDocumentExpired(t *testing.T) {
	e := newEnv(t) // now: 2026-12-16 12:00 UTC
	for doc, ok := range map[string]bool{
		"2026-12-15": false, // yesterday
		"2020-01-01": false,
		"2026-12-16": true, // today is its last valid day
		"2026-12-17": true,
	} {
		c := newCase(&e.device.PublicKey, e.now)
		c.claims["doc"].(map[string]any)["doc_expiry"] = doc
		_, err := e.check(t, c, false)
		if ok && err != nil {
			t.Fatalf("%s: %v", doc, err)
		}
		if !ok && !errors.Is(err, ErrIVRDocExpired) {
			t.Fatalf("%s: %v", doc, err)
		}
	}
}

// Commitments computed by the identity verifier's own code
// (verifier/crypto.py commit(value, salt), Python 3.14, and confirmed with
// node's crypto) are opened by this verifier byte for byte, for an ASCII
// value and a non-ASCII one (NFC, UTF-8).
func TestIVRCommitmentVectorsFromTheIdentityVerifier(t *testing.T) {
	salt1 := jose.B64([]byte{0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f})
	salt2 := jose.B64([]byte{0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7, 0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff})
	if salt1 != "AAECAwQFBgcICQoLDA0ODw" || salt2 != "8PHy8_T19vf4-fr7_P3-_w" {
		t.Fatalf("salts %s %s", salt1, salt2)
	}
	nonASCII := "Zo\u00eb \u00c5ngstr\u00f6m" // "Zoë Ångström"
	if hex.EncodeToString([]byte(nonASCII)) != "5a6fc3ab20c3856e67737472c3b66d" {
		t.Fatal("the non-ASCII value is not the UTF-8 the vector was made from")
	}
	commitments := map[string]string{
		"given_name":  "F1DFCC8H8EvXf1hIk0YAB42hYYSWu5lEft4O_cufvWI", // commit("Alice", salt1)
		"family_name": "v5hAYv48LSbCu1Ods5FhYQeQdtSMGYBwP9Qpw2l6Mz4", // commit("Zoë Ångström", salt2)
		"birthdate":   "X6sZjWXcMxd2Im21m_MSGfahOMBrSwm1TJkH2evhsN8", // commit("1990-05-17", salt1)
	}
	m := IVRMaterial{Fields: map[string]IVRField{
		"given_name":  {Value: "Alice", Salt: salt1},
		"family_name": {Value: nonASCII, Salt: salt2},
		"birthdate":   {Value: "1990-05-17", Salt: salt1},
	}}
	got, err := openFields(m, commitments)
	if err != nil || got["family_name"] != nonASCII || len(got) != 3 {
		t.Fatalf("%v %v", got, err)
	}
	// Through the whole check too, in a receipt carrying these commitments.
	e := newEnv(t)
	c := newCase(&e.device.PublicKey, e.now)
	for f, v := range commitments {
		c.claims["commitments"].(map[string]any)[f] = v
	}
	c.fields = m.Fields
	r, err := e.check(t, c, false)
	if err != nil || attrs(r)["family_name_id"] != nonASCII {
		t.Fatalf("%v %v", r, err)
	}
	// The decomposed form (e + combining diaeresis) is other bytes, and
	// does not open the commitment: no normalisation happens here.
	m.Fields["family_name"] = IVRField{Value: "Zoe\u0308 \u00c5ngstr\u00f6m", Salt: salt2}
	if _, err := openFields(m, commitments); err == nil {
		t.Fatal("a decomposed value opened the NFC commitment")
	}
}
