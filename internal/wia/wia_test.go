// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package wia

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
)

// A token signed by the wallet-provider key but typed as anything other
// than a WIA, such as privasys.id's iOS key attestation statement, is
// refused.
func TestOnlyWIATyp(t *testing.T) {
	wp, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	dev, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	j := jose.ECJWK(&wp.PublicKey)
	j.Kid = "wp1"
	set := JWKS{Keys: []jose.JWK{j}}
	claims := map[string]any{"exp": time.Now().Add(time.Hour).Unix(), "cnf": map[string]any{"jwk": jose.ECJWK(&dev.PublicKey)}}
	good, _ := jose.Sign(wp, "wp1", Typ, claims)
	if _, err := Verify(set, good, &dev.PublicKey, time.Now()); err != nil {
		t.Fatal(err)
	}
	for _, typ := range []string{"privasys-key-attestation+jwt", "JWT", ""} {
		tok, _ := jose.Sign(wp, "wp1", typ, claims)
		if _, err := Verify(set, tok, &dev.PublicKey, time.Now()); err == nil {
			t.Errorf("typ %q accepted as a WIA", typ)
		}
	}
}
