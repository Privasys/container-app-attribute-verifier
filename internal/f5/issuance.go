// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

package f5

import (
	"errors"
	"net/url"
	"time"

	"github.com/Privasys/container-app-attribute-verifier/internal/jose"
	"github.com/Privasys/container-app-attribute-verifier/internal/keyattest"
	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/oid4vci"
	"github.com/Privasys/container-app-attribute-verifier/internal/server"
)

// VCT is the credential type the verifier issues.
const VCT = "https://vct.privasys.org/verified-attributes/v1"

// Deps is what issuance is built from. The verifier keeps no state apart
// from its keys (F5 decision 18): nothing here is stored.
type Deps struct {
	Issuer string // the verifier's public https origin, the credentials' iss
	Dev    bool   // a dev build
	Mac    keys.Mac
	Pair   *keys.Pair
	// WalletKeys returns privasys.id's wallet-provider keys, which also sign
	// the iOS key attestation statements.
	WalletKeys func() []jose.JWK
	// Revoked is Google's attestation status list.
	Revoked keyattest.Revocations
	Now     func() time.Time
}

// Build assembles the issuer.
func Build(d Deps) (*server.Issuance, error) {
	if d.Pair == nil || d.Mac == nil || d.Revoked == nil || d.WalletKeys == nil {
		return nil, errors.New("f5: incomplete issuance dependencies")
	}
	u, err := url.Parse(d.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return nil, errors.New("f5: the issuer must be a bare https origin")
	}
	now := d.Now
	if now == nil {
		now = time.Now
	}
	nk, err := keys.DeriveNonceKey(d.Mac)
	if err != nil {
		return nil, err
	}
	att := &keyattest.Attestor{
		Android: &keyattest.Android{Roots: keyattest.GoogleRoots(), Package: keyattest.WalletPackage,
			Digests: [][]byte{keyattest.WalletSigningDigest}, Revoked: d.Revoked, Now: now,
			CustomOS: keyattest.CustomOSBootKeys()},
		IOS: &keyattest.IOS{Keys: d.WalletKeys, Now: now, Skew: time.Minute},
	}
	is := &oid4vci.Issuer{Iss: d.Issuer, Vct: VCT, Signers: d.Pair.Signers(), Nonces: &oid4vci.Nonces{Key: nk, Now: now},
		Attest: att, Now: now, Skew: time.Minute}
	return &server.Issuance{Issuer: is, Pair: d.Pair.Pinned(), Dev: d.Dev}, nil
}
