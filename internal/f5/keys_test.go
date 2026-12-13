// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package f5

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/platform"
)

func testMac(m []byte) ([]byte, error) {
	h := hmac.New(sha256.New, bytes.Repeat([]byte{0x0b}, 32))
	h.Write(m)
	return h.Sum(nil), nil
}

func TestPairPublishesBothHashesBeforeSigning(t *testing.T) {
	var mu sync.Mutex
	got := map[string][]byte{}
	refuse := true
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			OID   string `json:"oid"`
			Value string `json:"value_b64"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		mu.Lock()
		defer mu.Unlock()
		if refuse {
			http.Error(w, "down", 502)
			return
		}
		got[in.OID], _ = base64.StdEncoding.DecodeString(in.Value)
	}))
	defer ts.Close()
	p, att, err := Pair(testMac, platform.NewManager(ts.URL, "av", "tok"), true, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Signers() {
		if _, err := s.SignRaw([]byte("x")); !errors.Is(err, platform.ErrKeyNotAttested) {
			t.Fatalf("%s signed before attestation: %v", s.Alg(), err)
		}
	}
	mu.Lock()
	refuse = false
	mu.Unlock()
	if err := att.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, s := range p.Signers() {
		if _, err := s.SignRaw([]byte("x")); err != nil {
			t.Fatalf("%s after attestation: %v", s.Alg(), err)
		}
	}
	spki, _ := p.ES256.SPKISHA256()
	mu.Lock()
	defer mu.Unlock()
	if !bytes.Equal(got[platform.OIDSigningKey], spki) || !bytes.Equal(got[platform.OIDMLDSAKey], p.MLDSA.RawSHA256()) ||
		string(got[platform.OIDDevBuild]) != "dev" {
		t.Fatalf("published %v", got)
	}
}

func TestProductionPairPublishesNoDevMarker(t *testing.T) {
	var got []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			OID string `json:"oid"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		got = append(got, in.OID)
	}))
	defer ts.Close()
	_, att, _ := Pair(testMac, platform.NewManager(ts.URL, "av", "tok"), true, false)
	if err := att.Publish(t.Context()); err != nil {
		t.Fatal(err)
	}
	for _, o := range got {
		if o == platform.OIDDevBuild {
			t.Fatal("a production pair published 5.4.11")
		}
	}
}

func TestRetiredKeySignsNothing(t *testing.T) {
	old, err := keys.LoadSigner(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	Retire(old)
	if _, err := old.Sign("test", map[string]any{"n": 1}); !errors.Is(err, ErrRetired) {
		t.Fatalf("the retired key signed: %v", err)
	}
}
