// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package statuslist

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

type es struct{ k *ecdsa.PrivateKey }

func (e es) Kid() string                       { return "kid-es" }
func (e es) Alg() string                       { return jose.AlgES256 }
func (e es) SignRaw(in []byte) ([]byte, error) { return jose.SignES256Raw(e.k, in) }

// The draft's Appendix C vector for bits = 1.
func TestSpecVector(t *testing.T) {
	bits, err := Decode("eNrbuRgAAhcBXQ", 16)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(bits, []byte{0xb9, 0xa3}) {
		t.Fatalf("decoded %x, want b9a3", bits)
	}
	want := []bool{true, false, false, true, true, true, false, true, true, true, false, false, false, true, false, true}
	for i, w := range want {
		if bit(bits, i) != w {
			t.Fatalf("index %d: %v, want %v", i, bit(bits, i), w)
		}
	}
	enc, _ := Encode([]byte{0xb9, 0xa3})
	back, _ := Decode(enc, 16)
	if !bytes.Equal(back, []byte{0xb9, 0xa3}) {
		t.Fatal("encode does not round-trip")
	}
}

func TestAllocateRevokeCheck(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l, err := New("https://verifier.privasys.org/status/1")
	if err != nil {
		t.Fatal(err)
	}
	a, _ := l.Allocate()
	b, _ := l.Allocate()
	if a == b {
		t.Fatal("an index was handed out twice")
	}
	if err := l.Revoke(b); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_800_000_000, 0)
	tok, err := l.Token(es{k}, now)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := jose.Parse(tok)
	if p.Header.Typ != Typ || p.Header.Alg != "ES256" {
		t.Fatalf("header %+v", p.Header)
	}
	var pl Payload
	p.Claims(&pl)
	if pl.Exp-pl.Iat != 7200 {
		t.Fatalf("the list is valid for %d s, want 7200", pl.Exp-pl.Iat)
	}
	if pl.TTL != 3600 || pl.StatusList.Bits != 1 {
		t.Fatalf("payload %+v", pl)
	}
	ok, err := Check(tok, &k.PublicKey, l.URI(), int64(a), now, time.Minute)
	if err != nil || !ok {
		t.Fatalf("an unrevoked index: %v %v", ok, err)
	}
	ok, err = Check(tok, &k.PublicKey, l.URI(), int64(b), now, time.Minute)
	if err != nil || ok {
		t.Fatalf("a revoked index: %v %v", ok, err)
	}
	if err := l.Revoke(12345); err == nil && !bit(l.used, 12345) {
		t.Fatal("an index never allocated was revoked")
	}
}

func TestCheckRefusals(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	l, _ := New("https://verifier.privasys.org/status/1")
	now := time.Unix(1_800_000_000, 0)
	tok, _ := l.Token(es{k}, now)
	cases := map[string]func() (bool, error){
		"another key": func() (bool, error) { return Check(tok, &other.PublicKey, l.URI(), 0, now, time.Minute) },
		"another list": func() (bool, error) {
			return Check(tok, &k.PublicKey, "https://verifier.privasys.org/status/2", 0, now, time.Minute)
		},
		"expired":           func() (bool, error) { return Check(tok, &k.PublicKey, l.URI(), 0, now.Add(3*time.Hour), time.Minute) },
		"issued in future":  func() (bool, error) { return Check(tok, &k.PublicKey, l.URI(), 0, now.Add(-time.Hour), time.Minute) },
		"index out of list": func() (bool, error) { return Check(tok, &k.PublicKey, l.URI(), Size, now, time.Minute) },
		"negative index":    func() (bool, error) { return Check(tok, &k.PublicKey, l.URI(), -1, now, time.Minute) },
	}
	// A credential-typed token presented as a status list (typ games).
	cred, _ := jose.SignCompact(es{k}, "dc+sd-jwt", map[string]any{"sub": l.URI(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 1, "lst": "eNrbuRgAAhcBXQ"}})
	cases["typ games"] = func() (bool, error) { return Check(cred, &k.PublicKey, l.URI(), 0, now, time.Minute) }
	two, _ := jose.SignCompact(es{k}, Typ, map[string]any{"sub": l.URI(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 2, "lst": "eNo76fITAAPfAgc"}})
	cases["bits 2"] = func() (bool, error) { return Check(two, &k.PublicKey, l.URI(), 0, now, time.Minute) }
	// A zlib bomb: a huge run of zeros.
	bomb, _ := Encode(make([]byte, 4*Size))
	big, _ := jose.SignCompact(es{k}, Typ, map[string]any{"sub": l.URI(), "iat": now.Unix(), "exp": now.Add(time.Hour).Unix(), "status_list": map[string]any{"bits": 1, "lst": bomb}})
	cases["inflates too large"] = func() (bool, error) { return Check(big, &k.PublicKey, l.URI(), 0, now, time.Minute) }
	for name, f := range cases {
		if ok, err := f(); err == nil {
			t.Errorf("%s: accepted (valid=%v)", name, ok)
		}
	}
}

func TestFullAtHalf(t *testing.T) {
	l, _ := New("https://verifier.privasys.org/status/1")
	l.nUsed = Size/2 - 1
	if _, err := l.Allocate(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Allocate(); err != ErrFull {
		t.Fatalf("allocation past half: %v", err)
	}
}

func TestStateRoundTrip(t *testing.T) {
	l, _ := New("https://verifier.privasys.org/status/1")
	a, _ := l.Allocate()
	l.Revoke(a)
	raw, _ := l.MarshalState()
	m, err := UnmarshalState(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !bit(m.revoked, a) || m.nUsed != 1 {
		t.Fatal("state does not round-trip")
	}
	// A state with a revoked bit on an unused index is refused.
	var s map[string]string
	json.Unmarshal(raw, &s)
	rev := make([]byte, Size/8)
	set(rev, (a+1)%Size)
	s["revoked"] = jose.B64(rev)
	bad, _ := json.Marshal(s)
	if _, err := UnmarshalState(bad); err == nil {
		t.Fatal("a revoked bit on an unused index was accepted")
	}
	if _, err := New("http://verifier/status/1"); err == nil {
		t.Fatal("an http list uri was accepted")
	}
}
