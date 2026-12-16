// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package f5

import (
	"testing"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
)

type noRevocations struct{}

func (noRevocations) Revoked(string) (bool, error) { return false, nil }

func deps(t *testing.T, issuer string) Deps {
	p, err := keys.DerivePair(testMac)
	if err != nil {
		t.Fatal(err)
	}
	open := func() error { return nil }
	p.ES256.Gate, p.MLDSA.Gate = open, open
	return Deps{Issuer: issuer, Mac: testMac, Pair: p,
		WalletKeys: func() []jose.JWK { return nil }, Revoked: noRevocations{}}
}

// Issuance holds no state: building it twice gives the same issuer, and
// nothing is opened that would need closing.
func TestBuild(t *testing.T) {
	is, err := Build(deps(t, "https://av.test"))
	if err != nil {
		t.Fatal(err)
	}
	if is.Issuer.Iss != "https://av.test" || is.Issuer.Vct != VCT || len(is.Pair) != 2 {
		t.Fatalf("issuer: %+v", is.Issuer)
	}
	for _, bad := range []string{"http://av.test", "https://av.test/x", "nope"} {
		if _, err := Build(deps(t, bad)); err == nil {
			t.Errorf("issuer %q accepted", bad)
		}
	}
	if _, err := Build(Deps{}); err == nil {
		t.Fatal("empty deps accepted")
	}
}
