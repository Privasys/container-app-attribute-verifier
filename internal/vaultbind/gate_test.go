// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/owner"
)

func TestGenesisGate(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	const sub = "owner-sub-example"
	now := time.Now()
	g := &GenesisGate{Approver: owner.Approver{Audience: "privasys-platform", Keys: map[string]*ecdsa.PublicKey{"k1": &key.PublicKey}},
		OwnerSub: sub, Now: func() time.Time { return now }}
	s := vectorStatement()
	s.Created, s.Exp = now.Unix(), now.Add(5*time.Minute).Unix()
	h := g.Handler()

	// Nothing pending: GET 404, POST refused.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vault/genesis", nil))
	if rec.Code != 404 {
		t.Fatalf("idle GET %d", rec.Code)
	}

	done := make(chan error, 1)
	go func() { done <- g.Await(context.Background(), s) }()
	var body map[string]any
	for i := 0; i < 100; i++ {
		rec = httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/vault/genesis", nil))
		if rec.Code == 200 {
			_ = json.Unmarshal(rec.Body.Bytes(), &body)
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	want, _ := s.Target()
	if body["target"] != want || body["operation"] != OpGenesis || body["handle"] != s.AppID {
		t.Fatalf("pending: %v", body)
	}

	sign := func(c map[string]any) string {
		text, _ := bindingText(s, sub, c["nonce"].(string), c["exp"].(int64))
		sum := sha256.Sum256([]byte(text))
		c["vault_op"] = jose.B64(sum[:])
		tok, _ := jose.Sign(key, "k1", "", c)
		return tok
	}
	claims := func() map[string]any {
		return map[string]any{"iss": "https://privasys.id", "sub": sub, "aud": "privasys-platform", "iat": now.Unix(),
			"exp": now.Add(2 * time.Minute).Unix(), "typ": "at+jwt", "amr": []string{"webauthn"}, "nonce": "bm9uY2U"}
	}
	post := func(tok string) int {
		raw, _ := json.Marshal(map[string]string{"token": tok})
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/vault/genesis", bytes.NewReader(raw)))
		return rec.Code
	}
	bad := claims()
	bad["sub"] = "someone-else"
	if code := post(sign(bad)); code != 403 {
		t.Fatalf("someone else's approval: %d", code)
	}
	select {
	case <-done:
		t.Fatal("released by a refused approval")
	default:
	}
	if code := post(sign(claims())); code != 200 {
		t.Fatalf("owner's approval: %d", code)
	}
	if err := <-done; err != nil {
		t.Fatalf("await: %v", err)
	}
	// Once approved, nothing is pending.
	if code := post(sign(claims())); code != 403 {
		t.Fatalf("approval after release: %d", code)
	}
}

func TestGenesisGateExpires(t *testing.T) {
	g := &GenesisGate{}
	s := vectorStatement()
	s.Exp = time.Now().Add(50 * time.Millisecond).Unix()
	s.Created = time.Now().Unix()
	if err := g.Await(context.Background(), s); err == nil {
		t.Fatal("an unapproved genesis passed")
	}
}
