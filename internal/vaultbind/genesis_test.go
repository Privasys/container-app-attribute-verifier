// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package vaultbind

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"strings"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/owner"
)

// privasys.id's vector (idp/internal/fido2/av_genesis_test.go): the binding
// text and vault_op for a given target.
func TestBindingTextMatchesPrivasysID(t *testing.T) {
	members := []string{strings.Repeat("11", 32), strings.Repeat("22", 32), strings.Repeat("33", 32), strings.Repeat("44", 32)}
	text, err := bindingTextFor(members, "304e0fe6-2f80-473a-a8c7-68916de8db65",
		"48fb69678efcf3bc2747467beeb1fe1d5986963db70f9ae878b782815d575e85", "owner-sub-example", "AAECAwQFBgcICQoLDA0ODw", 1797300000)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	if got := jose.B64(sum[:]); got != "acEXDDAnEgjc06dzQTW5JlTuX8F4nsjyT5QHO2v2g8E" {
		t.Fatalf("vault_op %s", got)
	}
}

// vectorStatement is the statement of the shared vector sent to Wallet and
// privasys.id; its target and binding are pinned below.
func vectorStatement() GenesisStatement {
	app := "304e0fe6-2f80-473a-a8c7-68916de8db65"
	return GenesisStatement{
		AppID: app, ConstellationID: "c-test", Exp: 1797300600,
		Handles:     []string{"apps.privasys.org/" + strings.ReplaceAll(app, "-", "") + "/anchors/issuance-0011223344556677", "apps.privasys.org/" + strings.ReplaceAll(app, "-", "") + "/f5/derive"},
		ImageDigest: strings.Repeat("5a", 32),
		Members: []GenesisMember{
			{MemberID: strings.Repeat("11", 32), Endpoint: "198.51.100.1:54330"},
			{MemberID: strings.Repeat("22", 32), Endpoint: "198.51.100.2:54330"},
			{MemberID: strings.Repeat("33", 32), Endpoint: "198.51.100.3:54330"},
		},
		MRENCLAVE: strings.Repeat("6b", 32), N: 3,
		Nonce: "c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0", Created: 1797300000,
	}
}

func TestGenesisVector(t *testing.T) {
	s := vectorStatement()
	c, err := jose.Canonical(s)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"app_id":"304e0fe6-2f80-473a-a8c7-68916de8db65","constellation_id":"c-test","exp":1797300600,"handles":["apps.privasys.org/304e0fe62f80473aa8c768916de8db65/anchors/issuance-0011223344556677","apps.privasys.org/304e0fe62f80473aa8c768916de8db65/f5/derive"],"image_digest":"` + strings.Repeat("5a", 32) + `","members":[{"endpoint":"198.51.100.1:54330","member_id":"` + strings.Repeat("11", 32) + `"},{"endpoint":"198.51.100.2:54330","member_id":"` + strings.Repeat("22", 32) + `"},{"endpoint":"198.51.100.3:54330","member_id":"` + strings.Repeat("33", 32) + `"}],"mrenclave":"` + strings.Repeat("6b", 32) + `","n":3,"nonce":"c3RhdGVtZW50LW5vbmNlLWZvci10aGUtZ2VuZXNpcy0"}`
	if string(c) != want {
		t.Fatalf("JCS\n%s\nwant\n%s", c, want)
	}
	target, err := s.Target()
	if err != nil {
		t.Fatal(err)
	}
	if target != "7655a2f32c59fa4cec264f36e481695eaf2d883dcc7a139e47d28daf9d4070b3" {
		t.Fatalf("target %s", target)
	}
	text, err := bindingText(s, "owner-sub-example", "AAECAwQFBgcICQoLDA0ODw", 1797300300)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	if got := jose.B64(sum[:]); got != "JV3fqds8xWNTOWqBkzpImMSzhsRw7aAMu61dQhZrI7o" {
		t.Fatalf("vault_op %s", got)
	}
}

func TestGenesisCheck(t *testing.T) {
	if err := vectorStatement().Check(); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*GenesisStatement){
		"app id hex":      func(s *GenesisStatement) { s.AppID = strings.ReplaceAll(s.AppID, "-", "") },
		"upper digest":    func(s *GenesisStatement) { s.ImageDigest = strings.ToUpper(s.ImageDigest) },
		"prefixed digest": func(s *GenesisStatement) { s.ImageDigest = "sha256:" + s.ImageDigest },
		"short nonce":     func(s *GenesisStatement) { s.Nonce = "abc" },
		"n":               func(s *GenesisStatement) { s.N = 4 },
		"unsorted":        func(s *GenesisStatement) { s.Members[0], s.Members[1] = s.Members[1], s.Members[0] },
		"repeat":          func(s *GenesisStatement) { s.Members[1] = s.Members[0] },
		"handles":         func(s *GenesisStatement) { s.Handles[0], s.Handles[1] = s.Handles[1], s.Handles[0] },
		"no exp":          func(s *GenesisStatement) { s.Exp = 0 },
	} {
		s := vectorStatement()
		mut(&s)
		if s.Check() == nil {
			t.Fatalf("%s accepted", name)
		}
	}
}

func TestVerifyGenesisApproval(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ap := owner.Approver{Audience: "privasys-platform", Keys: map[string]*ecdsa.PublicKey{"k1": &key.PublicKey}}
	s := vectorStatement()
	now := time.Unix(s.Created+30, 0)
	const sub = "owner-sub-example"
	token := func(signer *ecdsa.PrivateKey, kid string, mut func(map[string]any)) string {
		c := map[string]any{"iss": "https://privasys.id", "sub": sub, "aud": "privasys-platform", "iat": s.Created + 10,
			"exp": s.Created + 300, "typ": "at+jwt", "amr": []string{"webauthn"}, "nonce": "bm9uY2U"}
		if mut != nil {
			mut(c)
		}
		text, err := bindingText(s, c["sub"].(string), c["nonce"].(string), c["exp"].(int64))
		if err == nil {
			sum := sha256.Sum256([]byte(text))
			if _, set := c["vault_op"]; !set {
				c["vault_op"] = jose.B64(sum[:])
			}
		}
		tok, err := jose.Sign(signer, kid, "", c)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	var spent spentApprovals
	good := token(key, "k1", nil)
	if err := VerifyGenesisApproval(good, s, ap, sub, now, &spent); err != nil {
		t.Fatalf("good: %v", err)
	}
	if err := VerifyGenesisApproval(good, s, ap, sub, now, &spent); err == nil {
		t.Fatal("used twice")
	}
	other2 := s
	other2.Nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for name, tok := range map[string]string{
		"another key":     token(other, "k1", nil),
		"unknown kid":     token(key, "k2", nil),
		"issuer":          token(key, "k1", func(c map[string]any) { c["iss"] = "https://evil.example" }),
		"audience":        token(key, "k1", func(c map[string]any) { c["aud"] = "app:304e0fe6" }),
		"typ":             token(key, "k1", func(c map[string]any) { c["typ"] = "JWT" }),
		"no passkey":      token(key, "k1", func(c map[string]any) { c["amr"] = []string{"pwd"} }),
		"not the owner":   token(key, "k1", func(c map[string]any) { c["sub"] = "someone-else" }),
		"before":          token(key, "k1", func(c map[string]any) { c["iat"] = s.Created - 31 }),
		"outlives":        token(key, "k1", func(c map[string]any) { c["exp"] = s.Exp + 1 }),
		"expired":         token(key, "k1", func(c map[string]any) { c["exp"] = now.Unix() }),
		"other statement": token(key, "k1", func(c map[string]any) { c["vault_op"] = "x" }),
	} {
		var fresh spentApprovals
		if err := VerifyGenesisApproval(tok, s, ap, sub, now, &fresh); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	// Up to 30 s of clock difference is allowed.
	var skew spentApprovals
	if err := VerifyGenesisApproval(token(key, "k1", func(c map[string]any) { c["iat"] = s.Created - 30 }), s, ap, sub, now, &skew); err != nil {
		t.Fatalf("within skew: %v", err)
	}
	// A token for one statement never approves another.
	var fresh spentApprovals
	if err := VerifyGenesisApproval(token(key, "k1", nil), other2, ap, sub, now, &fresh); err == nil {
		t.Fatal("approved another statement")
	}
}
