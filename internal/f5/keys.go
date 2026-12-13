// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE.

// Package f5 assembles the verifier's post-cut-off machinery (plan section
// 8): the derived key pair and its attestation gate, then issuance.
package f5

import (
	"errors"

	"github.com/Privasys/container-app-attribute-verifier/internal/keys"
	"github.com/Privasys/container-app-attribute-verifier/internal/platform"
)

// ErrRetired refuses a signature by the pre-cut-off key: after the cut-off
// it only verifies (the 409 check), and signs nothing.
var ErrRetired = errors.New("the pre-release signing key is retired; it only verifies")

// Pair derives the key pair from mac and gates both halves on one
// attestation that publishes 5.4.3 (SHA-256 of the ES256 SPKI) and 5.4.4
// (SHA-256 of the raw ML-DSA-65 key), and 5.4.11 "dev" on a dev build, all
// before either half can sign.
func Pair(mac keys.Mac, m *platform.Manager, onPlatform, dev bool) (*keys.Pair, *platform.KeyAttestation, error) {
	p, err := keys.DerivePair(mac)
	if err != nil {
		return nil, nil, err
	}
	spki, err := p.ES256.SPKISHA256()
	if err != nil {
		return nil, nil, err
	}
	exts := []platform.Extension{
		{OID: platform.OIDSigningKey, Value: spki},
		{OID: platform.OIDMLDSAKey, Value: p.MLDSA.RawSHA256()},
	}
	if dev {
		exts = append(exts, platform.Extension{OID: platform.OIDDevBuild, Value: []byte("dev")})
	}
	att := platform.NewAttestation(m, exts, onPlatform)
	p.ES256.Gate, p.MLDSA.Gate = att.Require, att.Require
	return p, att, nil
}

// Retire makes the pre-cut-off key verify-only.
func Retire(old *keys.Signer) {
	old.Gate = func() error { return ErrRetired }
}
